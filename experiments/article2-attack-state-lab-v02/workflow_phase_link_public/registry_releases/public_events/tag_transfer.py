"""Transfer one public tag rule unchanged between two historical npm incidents."""

import argparse
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

if __package__:
    from .coverage import CONTROL, HOUR_TOTALS, INDEX, PACKAGE, VERSIONS, check, query, read_metadata
else:
    from coverage import CONTROL, HOUR_TOTALS, INDEX, PACKAGE, VERSIONS, check, query, read_metadata


CASES = (
    (PACKAGE, "faisalman/ua-parser-js", 3320710, (CONTROL, *VERSIONS)),
    ("eslint-scope", "eslint/eslint-scope", 78957124, ("3.7.1", "3.7.2", "3.7.3")),
)
ALIASES = """
SELECT id, full_name AS repo, toDate(min(time)) AS first_snapshot_utc
FROM github_repos_history WHERE id = {repo_id}
GROUP BY id, full_name ORDER BY full_name FORMAT JSONEachRow
"""
CREATIONS = """
SELECT ref, formatDateTime(created_at, '%FT%TZ', 'UTC') AS utc
FROM github_events
WHERE event_type = 'CreateEvent' AND ref_type = 'tag'
  AND repo_name IN ({names})
  AND created_at >= toDateTime('{day} 00:00:00', 'UTC')
  AND created_at < toDateTime('{next_day} 00:00:00', 'UTC')
ORDER BY created_at, ref FORMAT JSONEachRow
"""


def assess(version, released, tags, counts):
    seen = []
    for event in tags:
        time = datetime.fromisoformat(event["utc"])
        if event["ref"] in (version, "v" + version) and time + timedelta(seconds=1) <= released:
            seen.append((event["ref"], time))
    count = counts.get(released.hour, 0)
    if len(seen) == 1:
        status = "prior_tag_observed"
    elif count == 0:
        status = "publication_hour_missing_from_index"
    else:
        status = "no_unique_prior_tag_in_visible_records"
    return {
        "version": version, "npm_published_utc": released.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "world_index_rows_in_publication_hour": count, "prior_matching_events": len(seen),
        "observed_tag": seen[0][0] if len(seen) == 1 else None,
        "tag_created_utc": seen[0][1].strftime("%Y-%m-%dT%H:%M:%SZ") if len(seen) == 1 else None,
        "nominal_lead_ms": (released - seen[0][1]) // timedelta(milliseconds=1) if len(seen) == 1 else None,
        "status": status,
    }


def collect(read, search):
    result = []
    for package, official, repo_id, versions in CASES:
        registry = read("https://registry.npmjs.org/" + package)
        check(registry["name"] == package, "unexpected registry package")
        aliases = search(ALIASES.format(repo_id=repo_id))
        names = [row["repo"] for row in aliases]
        check(official in names and all(int(row["id"]) == repo_id for row in aliases),
              "official name is absent from indexed ID history")
        check(all(re.fullmatch(r"[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+", name) for name in names),
              "unexpected repository name")
        releases = []
        days = {}
        for version in versions:
            release = datetime.fromisoformat(registry["time"][version])
            metadata = registry["versions"].get(version)
            if metadata is not None:
                check(metadata["repository"]["url"] == "git+https://github.com/" + official + ".git",
                      "published version metadata identifies another repository")
            day = release.date()
            if day not in days:
                args = {"day": day, "next_day": day + timedelta(days=1)}
                hours = search(HOUR_TOTALS.format(**args))
                counts = {int(row["utc_hour"]): int(row["events"]) for row in hours}
                tags = search(CREATIONS.format(names=",".join("'" + n + "'" for n in names), **args))
                days[day] = counts, tags
            counts, tags = days[day]
            row = assess(version, release, tags, counts)
            row["registry_version_repository_available"] = metadata is not None
            releases.append(row)
        result.append({"package": package, "repository": official, "repository_id": repo_id,
                       "indexed_name_history": aliases, "releases": releases})
    return {"source_index": INDEX, "packages": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = collect(read_metadata, query)
    if args.verify:
        check(result == json.loads(Path(__file__).with_name("tag_transfer.json").read_bytes()),
              "metadata changed since the frozen transfer audit")
    print(json.dumps(result, indent=2))
