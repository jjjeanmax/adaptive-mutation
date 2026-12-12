"""Verify an ordinary release tag and archive coverage at the six later releases."""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

if __package__:
    from ..audit import PACKAGE, SOURCES, check, read_metadata
    from ..intent import VERSIONS
else:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from audit import PACKAGE, SOURCES, check, read_metadata
    from intent import VERSIONS


INDEX = "https://play.clickhouse.com/"
CONTROL = "0.7.28"
# One query over the complete UTC day, without filtering by project or event type.
HOUR_TOTALS = """
SELECT toHour(created_at, 'UTC') AS utc_hour, count() AS events
FROM github_events
WHERE created_at >= toDateTime('{day} 00:00:00', 'UTC')
  AND created_at < toDateTime('{next_day} 00:00:00', 'UTC')
GROUP BY utc_hour ORDER BY utc_hour FORMAT JSONEachRow
"""
# Same exact-tag rule on the full release day for both the April control and October case.
TAGS = """
SELECT ref, formatDateTime(created_at, '%FT%TZ', 'UTC') AS event_utc
FROM github_events
WHERE event_type = 'CreateEvent' AND ref_type = 'tag'
  AND repo_name = 'faisalman/ua-parser-js' AND actor_login = 'faisalman'
  AND created_at >= toDateTime('{day} 00:00:00', 'UTC')
  AND created_at < toDateTime('{next_day} 00:00:00', 'UTC')
ORDER BY created_at, ref FORMAT JSONEachRow
"""


def query(sql):
    url = INDEX + "?" + urlencode({"user": "play", "query": sql})
    request = Request(url, headers={"User-Agent": "Public-release-metadata-audit"})
    with urlopen(request, timeout=30) as reply:
        rows = reply.read(100_001)
        check(len(rows) <= 100_000, "unexpected size of aggregate response")
    return [json.loads(line) for line in rows.splitlines()]


def classify(version, publication, counts, tags):
    published = datetime.fromisoformat(publication)
    tagged = [datetime.fromisoformat(row["event_utc"]) for row in tags if row["ref"] == version]
    prior = [t for t in tagged if t + timedelta(seconds=1) <= published]
    archive_rows = counts.get(published.hour, 0)
    result = {
        "version": version, "published_utc": publication,
        "indexed_events_all_projects_in_publication_hour": archive_rows,
        "observed_prior_exact_tag_utc": None, "nominal_lead_ms": None,
    }
    if len(prior) == 1:
        result.update(status="prior_tag_observed",
                      observed_prior_exact_tag_utc=prior[0].strftime("%Y-%m-%dT%H:%M:%SZ"),
                      nominal_lead_ms=(published - prior[0]) // timedelta(milliseconds=1))
    elif archive_rows == 0:
        result["status"] = "publication_hour_missing_from_index"
    else:
        result["status"] = "no_unique_prior_tag_in_visible_records"
    return result


def collect(registry, search):
    check(registry["name"] == PACKAGE, "wrong registry")
    versions = (CONTROL, *VERSIONS)
    days = sorted({registry["time"][v][:10] for v in versions})
    summaries = []
    events = []
    for day in days:
        tomorrow = datetime.fromisoformat(day).date() + timedelta(days=1)
        arguments = {"day": day, "next_day": tomorrow}
        hours = search(HOUR_TOTALS.format(**arguments))
        counts = {int(row["utc_hour"]): int(row["events"]) for row in hours}
        check(len(counts) == len(hours) and all(0 <= h < 24 for h in counts), "invalid index response")
        tags = search(TAGS.format(**arguments))
        summaries.append({"utc_day": day, "hours_with_any_indexed_events": sorted(counts)})
        for version in versions:
            publication = registry["time"][version]
            if publication.startswith(day + "T"):
                events.append(classify(version, publication, counts, tags))
    return {"package": PACKAGE, "archive_table": "default.github_events", "days": summaries,
            "releases": events}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = collect(read_metadata(SOURCES["registry"]), query)
    if args.verify:
        expected = json.loads(Path(__file__).with_name("result.json").read_bytes())
        check(result == expected, "index or registry result differs from the frozen extract")
    print(json.dumps(result, indent=2))
