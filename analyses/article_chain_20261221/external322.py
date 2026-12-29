"""Compare public event types and outcome clocks. No messages or code in output."""
import json
from collections import Counter, defaultdict
from datetime import datetime
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

SQL = """
SELECT number, event_type, action, toUnixTimestamp(created_at) AS utc, merged,
       actor_login = 'github-actions[bot]' AS service,
       actor_login = 'hackerbot-claw' AS subject
FROM github_events
WHERE created_at >= '2026-02-14' AND created_at < '2026-03-16'
  AND repo_name = 'ambient-code/platform'
  AND ((event_type = 'IssueCommentEvent' AND action = 'created')
    OR (event_type = 'PullRequestEvent' AND action IN ('opened', 'merged', 'closed')))
ORDER BY created_at
"""



def query(sql):
    endpoint = 'https://play.clickhouse.com/?' + urlencode(
        {'user': 'play', 'query': sql + ' FORMAT JSONEachRow'})
    request = Request(endpoint, headers={'User-Agent': 'public-event-clock-review'})
    with urlopen(request, timeout=30) as reply:
        return [json.loads(line) for line in reply if line.strip()]


def audit():
    groups = defaultdict(list)
    for row in query(SQL):
        groups[row["number"]].append(row)
    checks = Counter()
    spans = defaultdict(list)
    for number, rows in groups.items():
        terminals = [r for r in rows if r["action"] in ("closed", "merged")]
        service = [r["utc"] for r in rows if r["service"] and r["action"] == "created"]
        if not service or not terminals or service[0] >= terminals[0]["utc"]:
            continue
        if len(terminals) != 1:
            raise ValueError("Check multiple outcomes")
        final = terminals[0]
        if number in (732, 733):
            (comment,) = [r["utc"] for r in rows if r["subject"] and r["action"] == "created"]
            print("Incident", number, service[0] - comment, final["utc"] - service[0],
                  final["utc"] - comment, final["subject"], final["action"],
                  sum(r["action"] == "opened" for r in rows))
        elif any(r["subject"] for r in rows):
            raise ValueError("Check comparison set")
        try:
            with urlopen(f"https://api.github.com/repos/ambient-code/platform/pulls/{number}",
                         timeout=20) as response:
                pr = json.load(response)
        except HTTPError as exc:
            if exc.code != 404:
                raise
            checks["404"] += 1
            continue
        expected = "merged" if pr["merged"] else "closed"
        ref = pr["merged_at"] if pr["merged"] else pr["closed_at"]
        checks["action"] += final["action"] == expected
        checks["flag"] += bool(final["merged"]) == pr["merged"]
        difference = final["utc"] - int(datetime.fromisoformat(ref).timestamp())
        checks["time"] += difference == 0
        if difference:
            print("Index minus card, seconds", number, difference)
        checks["zero"] += final["merged"] == 0
        spans[expected].append(final["utc"] - service[0])
    print(checks)
    for kind, values in spans.items():
        print(kind, len(values), min(values), max(values))


if __name__ == "__main__":
    audit()
