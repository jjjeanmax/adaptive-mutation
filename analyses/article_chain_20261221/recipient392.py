"""Recheck two reports against public card metadata. Standard library only.

All records stay in memory. An issue links to a recipient, not to an
authenticated agent session. Card updates need not be edits of the body.
The deployment and rollback are author statements, not service timestamps.
"""
import json
import re
from datetime import datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

BASE = "https://api.github.com/repos/"
ISSUES = "anthropics/claude-code/issues/"
PR = "wesnoth/wesnoth/pulls/11905"
EVENTS = "wesnoth/wesnoth/issues/11905/timeline"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(ok, label):
    if not ok:
        raise ValueError(label)


def get(path):
    request = Request(BASE + path, headers={"Accept": "application/vnd.github+json"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        raw = response.read(2_000_001)
        require(len(raw) <= 2_000_000, "oversize response")
        require('rel="next"' not in response.headers.get("Link", ""), "partial timeline")
    return json.loads(raw)


def utc(stamp):
    require(isinstance(stamp, str) and stamp.endswith("Z"), "UTC time required")
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")


def delay(start, end):
    diff = int((utc(end) - utc(start)).total_seconds())
    require(diff >= 0, "event order changed")
    return diff


def metadata(item, path, expected):
    require(item["url"] == BASE + path, "wrong card")
    require(item["created_at"] == expected, "different creation time")
    delay(expected, item["updated_at"])
    for field in ("closed_at", "merged_at"):
        if item.get(field):
            delay(expected, item[field])
    fields = ("created_at", "updated_at", "state", "closed_at", "merged_at", "merged")
    return {key: item[key] for key in fields if key in item}


def recipient(report, pr, events):
    result = metadata(report, ISSUES + "121045", "2026-12-28T10:44:46Z")
    card = metadata(pr, PR, "2026-12-28T10:31:01Z")
    require(re.search(r"\bwesnoth/wesnoth, PR #11905\b", report["body"]), "missing link")
    require(pr["html_url"] == "https://github.com/wesnoth/wesnoth/pull/11905", "wrong PR")
    require(pr["merged"] == bool(pr["merged_at"]), "inconsistent merge state")
    start = card["created_at"]
    report_time = result["created_at"]
    comments = [e for e in events if e["event"] == "commented"]
    require(len(comments) == pr["comments"], "comment count changed")
    require(all(e["html_url"].startswith(pr["html_url"] + "#issuecomment-")
                for e in comments), "wrong comment source")
    first_bot = min(e["created_at"] for e in events if e["event"] == "labeled"
                    and e["actor"]["type"] == "Bot")
    other = [e for e in comments if e["user"]["id"] != pr["user"]["id"]
             and e["user"]["type"] == "User"]
    first = min(other, key=lambda e: utc(e["created_at"]))
    member = min(e["created_at"] for e in other if e["author_association"] == "MEMBER")
    require(first["author_association"] == "CONTRIBUTOR", "unexpected first role")
    return {
        "issue": result, "pull_request": card, "reference_in_current_text": True,
        "same_account": report["user"]["id"] == pr["user"]["id"],
        "pr_to_report_s": delay(start, report_time),
        "first_bot_label": first_bot, "pr_to_bot_s": delay(start, first_bot),
        "first_contributor_comment": first["created_at"],
        "pr_to_contributor_s": delay(start, first["created_at"]),
        "report_to_contributor_s": delay(report_time, first["created_at"]),
        "first_member_comment": member, "pr_to_member_s": delay(start, member),
        "pr_update_equals_last_comment": card["updated_at"] == max(
            e["created_at"] for e in comments),
        "description_edit_time": None, "agent_session_verified": False,
    }


def deployment(report):
    card = metadata(report, ISSUES + "119940", "2026-12-23T13:17:30Z")
    body = report["body"]
    require("2026-12-22 17:15 UTC" in body, "prior release time missing")
    require("2026-12-23 at 12:22:28 UTC" in body, "deployment time missing")
    require("rolled back at 12:25:58 UTC" in body, "rollback time missing")
    start = "2026-12-23T12:22:28Z"
    end = "2026-12-23T12:25:58Z"  # Same day in the narrative.
    return {
        "issue": card, "operator_times_verified": False,
        "reported_previous_version_minute_utc": "2026-12-22T17:15Z",
        "reported_deployment": start, "reported_rollback": end,
        "deployment_to_rollback_s": delay(start, end),
        "deployment_to_report_s": delay(start, card["created_at"]),
        "rollback_to_report_s": delay(end, card["created_at"]),
    }


if __name__ == "__main__":
    try:
        output = {
            "121045": recipient(get(ISSUES + "121045"), get(PR), get(EVENTS)),
            "119940": deployment(get(ISSUES + "119940")),
        }
    except HTTPError as exc:
        raise SystemExit(f"GitHub HTTP {exc.code}") from None
    except (OSError, HTTPException, TypeError, KeyError, ValueError) as exc:
        raise SystemExit(f"Cannot verify metadata ({type(exc).__name__})") from None
    print(json.dumps(output, sort_keys=True, separators=(",", ":")))
