"""Two retrospective pairs. No incident labels are inferred."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.parse import quote
from urllib.request import urlopen


SQL = """SELECT number, action, toString(created_at, 'UTC') AS utc,
       actor_login = 'clawsweeper[bot]' AS by_bot, head_sha
FROM github_events
WHERE repo_name = 'openclaw/openclaw'
  AND event_type = 'PullRequestEvent'
  AND file_time >= '2026-05-24 00:00:00'
  AND file_time < '2026-05-26 00:00:00'
  AND number IN (83873, 86219)
  AND action IN ('closed', 'reopened')
ORDER BY number, created_at FORMAT JSONEachRow"""


def load():
    return json.loads(Path(__file__).with_name("events.json").read_text(encoding="utf-8"))


def require(condition):
    if not condition:
        raise ValueError("missing or inconsistent timeline")


def delta(end, begin):
    def utc(t):
        return datetime.strptime(t.replace(" ", "T").rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
    return int((utc(end) - utc(begin)).total_seconds())


def audit(data):
    pulls = {p: rest for p, *rest in data["pulls"]}
    require(len(pulls) == len(data["pulls"]) == 4)
    commands = data["commands"]
    require(len({x[1] for x in commands}) == len(commands))
    require({x[0] for x in commands} == {75922, 85733})
    out = {}
    for p in (75922, 85733):
        finish, head, commit, bot = pulls[p]
        require(commit and type(bot) is bool)
        rows = [r for r in commands if r[0] == p]
        require(all(delta(r[3], r[2]) >= 0 and delta(finish, r[3]) > 0 for r in rows))
        [stop] = [r for r in rows if r[4] == "stop"]
        [ack] = [r for r in rows if r[4] == "ack_stop"]
        require(ack[5] == stop[1] and delta(ack[2], stop[3]) > 0)
        requests = [r[3] for r in rows if r[4] == "automerge"]
        require(min(requests) < stop[2])
        out[p] = dict(merge_by_bot=bot, stop_to_ack_s=delta(ack[3], stop[3]),
                      ack_to_merge_s=delta(finish, ack[3]), same_head=head == ack[6],
                      repeated_requests=sum(t > ack[3] for t in requests))
    require(len(data["mirror"]) == 3 and len(data["closed_by_bot"]) == 2)
    for p, _, note, reason in data["closed_by_bot"]:
        require(p not in out and reason == "duplicate_or_superseded")
        finish, head, commit, _ = pulls[p]
        [closed] = [r for r in data["mirror"] if r[:2] == [p, "closed"]]
        require(closed[3] == 1 and len(closed[4]) == 40)
        report = dict(note_minus_event_s=delta(note, closed[2]),
                      same_final_head=head == closed[4])
        if commit:
            [reopened] = [r for r in data["mirror"] if r[:2] == [p, "reopened"]]
            require(reopened[3] == 0 and delta(finish, reopened[2]) > 0)
            require(delta(reopened[2], closed[2]) > 0)
            report.update(reopened_after_s=delta(reopened[2], closed[2]),
                          same_reopened_head=closed[4] == reopened[4])
        else:
            report.update(api_minus_event_s=delta(finish, closed[2]))
        out[p] = report
    return out


def verify_platform(data):
    with urlopen("https://play.clickhouse.com/?user=play&query=" + quote(SQL), timeout=30) as reply:
        fields = ("number", "action", "utc", "by_bot", "head_sha")
        require([[row[k] for k in fields] for row in map(json.loads, reply)] == data["mirror"])
    for p, finish, _, commit, by_bot in data["pulls"]:
        if commit is None:
            continue
        with urlopen(f"https://github.com/openclaw/openclaw/pull/{p}", timeout=30) as reply:
            page = reply.read().decode()
        matches = []
        for m in re.finditer(r'data-test-selector="pr-timeline-events-actor-profile-link"[^>]*>([^<]+)</a>', page):
            view = page[m.end():m.end()+1400]
            text = " ".join(re.sub("<[^>]+>", "", view).split())
            if re.match(r"(Bot )?merged commit " + commit[:7], text):
                require(f'datetime="{finish}"' in view)
                matches.append(m[1].lower() == "clawsweeper")
        require(matches == [by_bot])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-platform", action="store_true")
    records = load()
    if parser.parse_args().verify_platform:
        verify_platform(records)
    print(json.dumps(audit(records), indent=2))
