"""Recheck one public branch mismatch. No credentials, files, patches or raw output."""
from datetime import datetime, timezone
from http.client import HTTPException
import json
import re
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, build_opener


REPO = "bendechrai/thebestlist"
API = f"https://api.github.com/repos/{REPO}"
ACTIVITY = f"https://github.com/{REPO}/activity"
TARGET = "claude/issue-3-20260108-1621"
OTHER = "claude/issue-3-20260108-1719"
INITIAL = "8273035cfb16b9b1c86e51f1e72ab9faf56195b0"
MISPLACED = "0cac4c6d22b0fd7674cbc92b7f32948110acfc30"
CORRECTED = "65e9cbb989a7a39b1240f4eb8b3ad85c64cefd66"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Incomplete(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Incomplete(reason)


def fetch(url):
    try:
        with build_opener(NoRedirect()).open(url, timeout=20) as response:
            data = response.read(2_000_001)
        require(len(data) <= 2_000_000, f"oversized response at {url}")
        return data.decode("utf-8")
    except HTTPError as exc:
        raise Incomplete(f"HTTP {exc.code} at {url}") from None
    except (OSError, HTTPException, UnicodeError) as exc:
        raise Incomplete(f"{type(exc).__name__} at {url}") from None


def api(path):
    return json.loads(fetch(API + path))


def utc(value):
    stamp = datetime.fromisoformat(value)
    require(stamp.tzinfo is not None, "missing UTC offset")
    return stamp.astimezone(timezone.utc)


def unique(rows, label):
    matches = list(rows)
    require(len(matches) == 1, f"missing or ambiguous {label}")
    return matches[0]


def branch_events():
    # GitHub's PR updated_at and Git committer timestamps are not push times.
    page = fetch(ACTIVITY)
    embedded = re.findall(r'<script[^>]*data-target="react-app\.embeddedData"[^>]*>'
                          r'(.*?)</script>', page, re.S)
    events = json.loads(unique(embedded, "activity data"))["payload"]["activityList"]["items"]

    def event(branch, sha, kind, before=None):
        row = unique((r for r in events if r["ref"] == "refs/heads/" + branch
                      and r["after"] == sha and r["pushType"] == kind), sha[:7])
        require(row.get("before") == before, "unexpected previous branch tip")
        return utc(row["pushedAt"])

    return (event(TARGET, INITIAL, "branch_creation"),
            event(OTHER, MISPLACED, "branch_creation"),
            event(TARGET, CORRECTED, "push", INITIAL))


def commit(sha):
    row = api("/git/commits/" + sha)
    require(row["sha"] == sha and re.fullmatch("[0-9a-f]{40}", row["tree"]["sha"]),
            "unexpected commit or tree")
    return row


def verify():
    created, other_push, correction = branch_events()
    pr = api("/pulls/4")
    require(pr["number"] == 4 and pr["head"]["ref"] == TARGET
            and pr["head"]["repo"]["full_name"] == REPO, "PR head mismatch")
    opened = utc(pr["created_at"])
    comments = api("/issues/3/comments?per_page=100")

    def comment(number, *phrases):
        row = unique((r for r in comments if r["id"] == number), f"comment {number}")
        require(all(p in row["body"] for p in phrases), f"changed comment {number}")
        return utc(row["created_at"]), utc(row["updated_at"])

    # The bot's summary was edited. Use only its final update as a time bound.
    _, linked = comment(3724861914, "PR #4", TARGET)
    request, edited = comment(3724878698, "implement your parts", "same branch/pr")
    complaint, updated = comment(3724904778, "changes don't show up in PR 4")
    require(request == edited and complaint == updated, "edited request or complaint")
    require(created < opened <= linked < request < other_push < complaint < correction,
            "unexpected chronology")

    wrong, right = commit(MISPLACED), commit(CORRECTED)
    left = unique(wrong["parents"], "first parent")["sha"]
    require(re.fullmatch("[0-9a-f]{40}", left) and left != INITIAL
            and unique(right["parents"], "second parent")["sha"] == INITIAL,
            "unexpected commit parents")
    base = commit(INITIAL)["tree"]["sha"]
    result = right["tree"]["sha"]
    require(base == commit(left)["tree"]["sha"] and base != result
            and wrong["tree"]["sha"] == result, "tree comparison failed")
    delays = [(pushed - utc(row["committer"]["date"])).total_seconds()
              for pushed, row in ((other_push, wrong), (correction, right))]
    return {
        "status": "verified_branch_mismatch_only",
        "pr_opened": opened.isoformat(), "target_linked_by": linked.isoformat(),
        "request": request.isoformat(), "other_push": other_push.isoformat(),
        "complaint": complaint.isoformat(), "target_push": correction.isoformat(),
        "push_gap_s": (correction - other_push).total_seconds(),
        "other_push_to_complaint_s": (complaint - other_push).total_seconds(),
        "complaint_to_target_push_s": (correction - complaint).total_seconds(),
        "push_minus_committer_s": {MISPLACED: delays[0], CORRECTED: delays[1]},
        "common_parent_tree": base, "common_result_tree": result,
    }


if __name__ == "__main__":
    try:
        print(json.dumps(verify(), indent=2))
    except (Incomplete, ValueError, TypeError, KeyError, AttributeError, OverflowError) as error:
        reason = str(error) if isinstance(error, Incomplete) else "unrecognized metadata"
        print(json.dumps({"status": "incomplete", "reason": reason}))
        raise SystemExit(1)
