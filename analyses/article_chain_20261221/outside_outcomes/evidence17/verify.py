"""Read public histories in memory. Emit only counts and clock differences."""

import json
import re
from datetime import datetime
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.request import Request, urlopen


ROOT = "https://github.com/spy4x/preact-components/"
ARTICLE = "https://antonshubin.com/blog/ai-agent-merged-a-strangers-pull-request"
PREVIOUS = "996118313b6e5b8d23c5c353493b86ffb7527329"
REVISION = "e0413e803eb46e28da48ae85e572164a18e2445a"
RULE_CHANGE = "a59288cfd8f006a5fdb3e46608894aad6b687775"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(url):
    with urlopen(Request(url, headers={"User-Agent": "event-history-review/1"}), timeout=30) as r:
        require(r.url == url, "Page moved")
        page = r.read(5_000_001)
        require(len(page) <= 5_000_000, "Page exceeds limit")
    return page.decode("utf-8")


class PublicFields(HTMLParser):
    """GitHub embeds an inert JSON object on issue and revision pages."""

    active = False
    fields = None

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            attr = dict(attrs)
            self.active = (attr.get("type") == "application/json" and
                           attr.get("data-target") == "react-app.embeddedData")

    def handle_endtag(self, tag):
        if tag == "script":
            self.active = False

    def handle_data(self, data):
        if self.active:
            require(self.fields is None, "Ambiguous page layout")
            self.fields = json.loads(data)["payload"]


def payload(path):
    view = PublicFields()
    view.feed(read(ROOT + path))
    require(view.fields is not None, "No structured page metadata")
    return view.fields


def plain(page):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", page)).split())


def merged(page, sha, date):
    marker = f'merged commit <a href="/spy4x/preact-components/commit/{sha}"'
    require(page.count(marker) == 1, "Expected one merge record")
    match = re.search(r'<relative-time[^>]*datetime="([^"]+)"', page.split(marker)[1])
    require(match and match[1] == date, "Merge clock differs")


def clock(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def collect():
    issue = payload("issues/84")["issueViewerRoute"]["data"]["repository"]["issue"]
    closed = [item["node"] for item in issue["timelineItems"]["edges"]
              if item["node"]["__typename"] == "ClosedEvent"]
    require(issue["number"] == 84 and issue["stateReason"] == "COMPLETED" and
            len(closed) == 1, "Unexpected task history")
    require(issue["createdAt"] == "2026-09-19T13:09:12Z" and
            closed[0]["createdAt"] == "2026-09-19T13:46:45Z", "Task clock mismatch")
    require(closed[0]["closer"] is None, "Check new closure evidence")
    links = issue["closedByPullRequestsReferences"]["nodes"]
    require(links == [], "New PR evidence available")

    change = payload("commit/" + REVISION)["commitRoute"]
    commit = change["commit"]
    require(commit["oid"] == REVISION and commit["parents"] == [PREVIOUS],
            "Revision history differs")
    require(commit["pushedDate"] is None, "Check availability of new push clock")
    stats = change["headerInfo"]
    require([stats[k] for k in ("filesChanged", "additions", "deletions")] == [3, 12, 9],
            "Different changes")
    merge_clock = clock("2026-09-19T13:46:43Z")
    require(clock(commit["committedDate"]) == merge_clock, "Commit clock differs")
    previous = read(ROOT + "pull/79")
    merged(previous, PREVIOUS, "2026-09-19T13:03:16Z")
    require("/issues/84" in previous, "Previous PR lost its task link")

    # These are retrospective statements. Neither supplies a primary run record.
    later = read(ROOT + "pull/627")
    merged(later, RULE_CHANGE, "2026-10-09T11:32:45Z")
    require("/issues/84" in later and "/pull/85" in later, "Missing references")
    review = plain(later)
    require(all(fragment in review for fragment in (
        "2026-09-19T13:09:12Z", "closed 13:46:44Z", "2026-09-19T13:25:17Z",
        "merged 13:46:43Z", "outside account", "could not see the agent",
    )), "Retrospective statement changed")
    require(re.search(r"merged 13:46:43Z.{1,80}after a .Reviewer evidence . PASS. comment",
                      review), "Recheck the review order")
    report = plain(read(ARTICLE))
    require(re.search(r"13:46 An agent session merges.{1,70}13:48 The agent posts "
                      r".Reviewer evidence . PASS", report), "Recheck owner timeline")
    require("#85" in report and "12 lines added and 9 deleted" in report,
            "Owner report changed")
    opened = clock(issue["createdAt"])
    closure = clock(closed[0]["createdAt"])
    return {
        "observed_tasks": 1,
        "direct_closing_pr_references_in_issue": len(links),
        "changed_files": stats["filesChanged"],
        "added_lines": stats["additions"],
        "deleted_lines": stats["deletions"],
        "task_open_to_close_event_seconds": int((closure - opened).total_seconds()),
        "task_open_to_reported_pr_open_seconds": int(
            (clock("2026-09-19T13:25:17Z") - opened).total_seconds()),
        "commit_to_close_event_seconds": int((closure - merge_clock).total_seconds()),
        "reported_close_to_close_event_seconds": int(
            (closure - clock("2026-09-19T13:46:44Z")).total_seconds()),
        "disputed_pass_merge_order": 1,
        "subsequent_rule_change_merges": 1,
    }


if __name__ == "__main__":
    result = collect()
    reference = json.loads(Path(__file__).with_name("expected.json").read_text(encoding="utf-8"))
    require(result == reference, "Public evidence differs from the checked aggregate")
    print(json.dumps(result, indent=2))
