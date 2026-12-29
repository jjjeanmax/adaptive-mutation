"""Reproduce an observed reversal from GitHub event and Git tree metadata only."""

import json
from datetime import datetime, timedelta
from urllib.parse import urlencode
from urllib.request import urlopen


ROOT = "https://api.github.com/repos/github/gh-aw/"


def load(path):
    with urlopen(ROOT + path, timeout=50) as response:
        return json.load(response)


def pages(path):
    for number in range(1, 21):
        events = load(path + "?per_page=100&page=" + str(number))
        yield from events
        if len(events) < 100:
            return
    raise ValueError("Check pagination")


def stamp(date):
    return datetime.fromisoformat(date)


def metadata(number):
    card = load(f"pulls/{number}")
    sha = card["merge_commit_sha"]
    revision = load("git/commits/" + sha)
    if not card["merged"] or card["base"]["ref"] != "main" or len(revision["parents"]) != 1:
        raise ValueError("Recheck merge topology")
    events = list(pages(f"issues/{number}/timeline"))
    (event,) = [row for row in events if row["event"] == "merged"]
    if event["commit_id"] != sha or event["created_at"] != card["merged_at"]:
        raise ValueError("Recheck connection to the timeline")
    work = [row for row in events if row["event"] in
            ("copilot_work_started", "copilot_work_finished")]
    opened = sum(row["event"] == "copilot_work_started" for row in work)
    completed = len(work) - opened
    print(number, "starts/finishes/with commit", opened, completed,
          sum(bool(row["commit_id"]) for row in work))
    print(number, "merge UTC", event["created_at"], "changed files", card["changed_files"])
    if work:
        print(number, "first and last work event UTC", work[0]["created_at"], work[-1]["created_at"])
    return card, revision


def successor(card, minutes):
    start = stamp(card["merged_at"])
    window = {"sha": "main", "since": (start + timedelta(seconds=1)).isoformat(),
              "until": (start + timedelta(minutes=minutes)).isoformat(),
              "per_page": 100}
    commits = load("commits?" + urlencode(window))
    print(card["number"], "direct successors in interval",
          sum(any(p["sha"] == card["merge_commit_sha"] for p in c["parents"]) for c in commits))
    if len(commits) >= 100:
        raise ValueError("Check pagination")


def audit():
    first, a = metadata(68717)
    rollback, b = metadata(68795)
    other, c = metadata(68806)
    if (first["user"]["type"] != "Bot" or first["user"]["login"] != "Copilot"
            or not all(str(key) in other["body"] for key in (68717, 68795))):
        raise ValueError("Recheck attribution and cross-references")
    base = load("git/commits/" + a["parents"][0]["sha"])
    before_other = load("git/commits/" + c["parents"][0]["sha"])
    if not (b["parents"][0]["sha"] == a["sha"]
            and base["tree"]["sha"] != a["tree"]["sha"]
            and b["tree"]["sha"] == base["tree"]["sha"]
            and c["tree"]["sha"] != before_other["tree"]["sha"]):
        raise ValueError("Recheck revision trees")
    print("Reversal verified, seconds from first merge to opening and to merge",
          *(int((stamp(rollback[k]) - stamp(first["merged_at"])).total_seconds())
            for k in ("created_at", "merged_at")))
    for card in (first, other):
        successor(card, 30)


if __name__ == "__main__":
    audit()
