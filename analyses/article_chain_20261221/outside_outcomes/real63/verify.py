"""Airbyte, April 2025. Verify five PR histories, only time and categorical fields retained."""
import argparse
from datetime import datetime
import html
import json
from pathlib import Path
import re
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
PROJECT = "https://github.com/airbytehq/airbyte/pull/"
NUMBERS = (58075, 58076, 58077, 58130, 58131)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def read(number, groups, assignments):
    with urlopen(PROJECT + str(number), timeout=30) as resp:
        page = resp.read(3_000_000).decode()
    versions = list(dict.fromkeys(re.findall(
        rf"/airbytehq/airbyte/pull/{number}/commits/([0-9a-f]{{40}})", page)))
    require(versions, "Missing commit links")
    times = list(re.finditer(r'<relative-time\b[^>]*datetime="(20[0-9:T-]+Z)"', page))
    row = dict(opened=None, prompt=None, group=None, stop=None, closed=None,
               previews=[], review=None, final_version_reviewed=False, merge=None)
    for i, match in enumerate(times):
        stamp = match.group(1)
        previous = page[match.start()-2200:match.start()]
        label = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", previous)).split())[-160:]
        body = page[match.end():times[i+1].start() if i+1 < len(times) else len(page)]
        if label.endswith("devin-ai-integration Bot commented"):
            if row["opened"] is None:
                row["opened"] = stamp
                run, = set(re.findall(r"app\.devin\.ai/sessions/([a-z0-9]{32})", body))
                row["group"] = groups.setdefault(run, len(groups)+1)
            if "Original prompt" in body:
                require(row["prompt"] is None, "Duplicate assignment copy")
                row["prompt"] = stamp
                prompt, = re.findall(r'data-snippet-clipboard-copy-content="([^"]+)"', body)
                normalized = html.unescape(prompt).strip()
                require(assignments.setdefault(run, normalized) == normalized,
                        "A session has different assignment copies")
                row["plan_requested"] = "Verify your plan with me before you begin." in body
            if "Stopping work on documentation link fixes" in body:
                row["stop"] = stamp
        elif label.endswith("devin-ai-integration Bot closed this"):
            row["closed"] = stamp
        elif label.endswith("approved these changes"):
            require(row["review"] is None, "Review history changed")
            row["review"] = stamp
            reviewed, = set(re.findall(r"/(?:commits|files)/([0-9a-f]{40})", body))
            require(reviewed in versions, "Unknown reviewed version")
            row["final_version_reviewed"] = reviewed == versions[-1]
        elif "merged commit" in label:
            row["merge"] = stamp
        elif label.endswith("vercel Bot deployed to Preview"):
            row["previews"].append([stamp, "reported_deployed"])
        elif label.endswith("vercel Bot had a problem deploying to Preview"):
            row["previews"].append([stamp, "reported_problem"])
    require(row["opened"] and row["prompt"] and row["previews"], "Incomplete history")
    require(bool(row["closed"]) != bool(row["merge"]), "Check terminal history")
    return row


def sources():
    groups, assignments = {}, {}
    return [read(n, groups, assignments) for n in NUMBERS]


def lag(a, b):
    return int((datetime.fromisoformat(a) - datetime.fromisoformat(b)).total_seconds())


def counts(rows):
    require(len(rows) == len(NUMBERS), "Missing task")
    stops = [r for r in rows if r["stop"]]
    stopped, = stops
    merged = [r for r in rows if r["merge"]]
    same = [r for r in rows if r["plan_requested"]]
    require(len(same) == 2 and same[0]["group"] == same[1]["group"], "Expected same plan request")
    without_review, = [r for r in merged if not r["review"]]
    sibling, = [r for r in merged if r["group"] == without_review["group"] and r["review"]]
    checks = {}
    # Use the final version for the retrospective match only. No claims about
    # what the branch looked like at the actual time of an approval.
    for delay in (0, 15, 30, 60):
        shared = local = exact = 0
        for r in merged:
            seen = [x for x in rows if x["group"] == r["group"] and x["review"]
                    and lag(r["merge"], x["review"]) > delay]
            shared += bool(seen)
            local += r in seen
            exact += r in seen and r["final_version_reviewed"]
        checks[str(delay)] = [shared, local, exact]
    first = [r["previews"][0] for r in rows]
    return {
        "distinct_session_references": len({r["group"] for r in rows}),
        "same_plan_first_preview": [r["previews"][0][1] for r in same],
        "same_plan_preview_to_merge_s": [lag(r["merge"], r["previews"][0][0]) for r in same],
        "sibling_review_to_unreviewed_merge_s": lag(without_review["merge"], sibling["review"]),
        "sibling_open_overlap_s": lag(sibling["merge"], without_review["opened"]),
        "prompt_copy_minus_open_s": [lag(r["prompt"], r["opened"]) for r in rows],
        "stop_to_close_s": lag(stopped["closed"], stopped["stop"]),
        "close_to_preview_event_s": lag(stopped["previews"][0][0], stopped["closed"]),
        "first_preview_from_open_s": [lag(x[0], r["opened"]) for x, r in zip(first, rows, strict=True)],
        "first_preview_problem": sum(x[1] == "reported_problem" for x in first),
        "merged": len(merged),
        "preview_event_before_merge": sum(lag(r["merge"], r["previews"][0][0]) > 0 for r in merged),
        "review_to_merge_s": [lag(r["merge"], r["review"]) if r["review"] else None for r in merged],
        "seen_by_session_pr_exact": checks,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="store_true", help="also reread five public GitHub PR histories")
    opts = parser.parse_args()
    saved = json.loads((HERE / "timeline.json").read_bytes())
    require(counts(saved["rows"]) == saved["counts"], "Recalculation mismatch")
    if opts.source:
        require(sources() == saved["rows"], "Live records or page structure changed")
        print("Five source histories matched.")
    print("Recalculated offsets, groups, review matches and preview events.")


if __name__ == "__main__":
    main()
