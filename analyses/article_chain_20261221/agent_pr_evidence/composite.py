"""Post-hoc cross-release audit with repository-level keys. No free text read."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import polars as pl

if __package__:
    from . import audit
    from .releases import inputs
else:
    import audit
    from releases import inputs


HERE = Path(__file__).resolve().parent
c = pl.col
KEY = ["repo", "number"]
PR_URL = r"^https://github\.com/([^/?# ]+/[^/?# ]+)/pull/(\d+)/?$"
REPO_URL = r"^https://(?:api\.github\.com/repos/|github\.com/)([^/?# ]+/[^/?# ]+)/?$"
OWNER = r"^([^/?# ]+/[^/?# ]+)$"


def safe_pairs(frame, keys):
    grouped = frame.drop_nulls(keys)
    return grouped.filter(pl.len().over(keys) == 1)


def left_data(raw):
    return raw.select(
        c("id").cast(pl.Int64).alias("pid"),
        c("repository").struct.field("full_name").str.to_lowercase().str.extract(OWNER).alias("repo"),
        c("number").cast(pl.Int64), audit.time("created_at", raw).alias("created"),
        audit.time("merged_at", raw).alias("merge"), audit.time("closed_at", raw).alias("close"),
    )


def right_data(raw):
    page = c("html_url").str.to_lowercase()
    api = c("repo_url").str.to_lowercase()
    return raw.select(
        c("id").cast(pl.Int64).alias("aid"),
        page.str.extract(PR_URL, 1).alias("repo"),
        api.str.extract(REPO_URL, 1).alias("reported"),
        page.str.extract(PR_URL, 2).cast(pl.Int64, strict=False).alias("parsed_number"),
        c("number").cast(pl.Int64),
        audit.time("created_at", raw).alias("created2"),
        audit.time("merged_at", raw).alias("merge2"),
        audit.time("closed_at", raw).alias("close2"),
    ).with_columns(
        ((c("repo") == c("reported")) & (c("number") == c("parsed_number"))).fill_null(False)
        .alias("agrees")
    )


def outcomes(frame):
    a, b = frame["merge"], frame["merge2"]
    first, other = a.is_not_null(), b.is_not_null()
    april = int(datetime(2026, 4, 1, tzinfo=timezone.utc).timestamp())
    includes = frame.filter(c("merge").is_not_null() & c("merge2").is_not_null())
    result = {
        "pairs": frame.height,
        "same_numeric_id": (frame["pid"] == frame["aid"]).sum(),
        "same_merge_second": (a == b).sum(),
        "different_merge_second": (a != b).sum(),
        "merged_neither": (~first & ~other).sum(),
        "merged_agentlogs_only": (first & ~other).sum(),
        "merged_agentlogs_only_april_onward": (first & ~other & (a >= april)).sum(),
        "merged_aidev_only": (~first & other).sum(),
        "merged_aidev_only_april_onward": (~first & other & (b >= april)).sum(),
        "same_close_second": (frame["close"] == frame["close2"]).sum(),
        "different_close_second": (frame["close"] != frame["close2"]).sum(),
        "missing_either_close": (frame["close"].is_null() | frame["close2"].is_null()).sum(),
        "both_merged": includes.height,
    }
    audit.check(sum(result[x] for x in ("merged_neither", "merged_agentlogs_only", "merged_aidev_only",
                                        "both_merged")) == frame.height, "incomplete status counts")
    audit.check((a == b).sum() + (a != b).sum() == includes.height, "incomplete times")
    return result


def identities(left, right):
    clean = right.filter(c("agrees"))
    primary = safe_pairs(left, KEY)
    secondary = safe_pairs(clean, KEY)
    matched = primary.join(secondary, on=KEY, validate="1:1")
    validated = matched.filter(c("created") == c("created2"))
    # Control ignoring the PR number. No merge or closure time in either join.
    one = safe_pairs(left, ["repo", "created"])
    two = safe_pairs(clean, ["repo", "created2"])
    temporal = one.join(two, left_on=["repo", "created"], right_on=["repo", "created2"],
                        validate="1:1", suffix="_b")
    # Negative control: omitting repository identity can also collide.
    third = safe_pairs(left, ["number", "created"]).join(
        safe_pairs(clean, ["number", "created2"]),
        left_on=["number", "created"], right_on=["number", "created2"], validate="1:1", suffix="_b"
    )
    return validated, {
        "agentlogs": left.height, "aidev": right.height,
        "agentlogs_invalid_repo": left["repo"].null_count(),
        "aidev_invalid_page": right["repo"].null_count(),
        "aidev_invalid_repository": right["reported"].null_count(),
        "aidev_disagree_or_missing": right.height - clean.height,
        "aidev_unique_repo_number": secondary.height,
        "agentlogs_unique_repo_number": primary.height,
        "both_unique_repo_number": matched.height,
        "different_creation": (matched["created"] != matched["created2"]).sum(),
        "missing_creation": (matched["created"].is_null() | matched["created2"].is_null()).sum(),
        "both_unique_repo_creation": temporal.height,
        "repo_creation_different_numbers": (temporal["number"] != temporal["number_b"]).sum(),
        "both_unique_number_creation": third.height,
        "number_creation_different_repo": (third["repo"] != third["repo_b"]).sum(),
        "validated_repositories": validated["repo"].n_unique(),
    }


def report(streams):
    # Recheck the preregistered numeric-ID results on the same bytes.
    audit.check(audit.report(streams) == json.loads((HERE / "result.json").read_bytes()),
                "changed numeric-ID results")
    source = audit.columns(streams, "pull_requests",
                           ["id", "number", "repository", "created_at", "closed_at", "merged_at"])
    second = audit.columns(streams, "pull_request",
                           ["id", "number", "html_url", "repo_url", "created_at", "closed_at", "merged_at"])
    left, right = left_data(source), right_data(second)
    valid, linkage = identities(left, right)
    outcomes2 = outcomes(valid)
    audit.check(linkage["both_unique_repo_number"] ==
                linkage["different_creation"] + linkage["missing_creation"] + valid.height,
                "incomplete pair checks")
    # Keep only re-confirmed acceptance times. Group labels remain AgentLogs references.
    events = valid.filter(c("merge") == c("merge2")).select("pid", "repo", "merge")
    tasks = audit.columns(streams, "agent_tasks", ["id", "repository", "created_at"])
    raw = audit.columns(streams, "agent_sessions", ["id", "task", "created_at", "pull_request_artifact"])
    timeline = raw.select(
        c("id").alias("sid"), c("task").struct.field("id").alias("tid"),
        audit.time("created_at", raw).alias("s"),
        c("pull_request_artifact").struct.field("id").cast(pl.Int64).alias("pid"),
    ).join(tasks.select(
        c("id").alias("tid"), audit.time("created_at", tasks).alias("t"),
        c("repository").struct.field("full_name").str.to_lowercase().alias("repo")
    ), on="tid", how="left", validate="m:1")
    guesses = audit.latest_prior(timeline.select("tid", "repo", "t", "s"), events)
    earlier = timeline.join(events.select("pid", "merge"), on="pid").filter(
        (c("t") < c("merge")) & (c("s") < c("merge"))
    )
    by_key = earlier.group_by("pid").agg(
        pl.when(c("tid").n_unique() == 1).then(c("tid").first()).alias("strict_key"))
    guesses = guesses.join(by_key, on="pid", how="left", validate="1:1")
    labels, _ = audit.linkage(streams, timeline)
    scored = guesses.join(labels, on="pid", validate="1:1")
    audit.check(scored.height == events.height, "missing references")
    return {"linkage": linkage, "outcomes": outcomes2,
            "confirmed_merge": {
                "task_references": audit.multiplicity(scored, "nt"),
                "session_references": audit.multiplicity(scored, "ns"),
                "one_task": audit.compare(scored.filter(c("nt") == 1)),
                "one_task_multiple_sessions": audit.compare(scored.filter(
                    (c("nt") == 1) & (c("ns") > 1))),
            }}


def verify(streams):
    audit.check(report(streams) == json.loads((HERE / "composite.json").read_bytes()),
                "changed cross-release totals")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    if parser.parse_args().verify:
        verify(inputs())
        print("OK post-hoc cross-release agreement")
    else:
        print(json.dumps(report(inputs()), indent=2, sort_keys=True, allow_nan=False))
